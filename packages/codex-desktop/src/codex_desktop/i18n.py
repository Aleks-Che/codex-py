"""Internationalization (EN / RU) catalog and helpers for codex-desktop."""
# ruff: noqa: RUF001

from __future__ import annotations

from typing import Any, Literal

Language = Literal["en", "ru"]

SUPPORTED_LANGUAGES: tuple[tuple[str, Language], ...] = (
    ("English", "en"),
    ("Русский", "ru"),
)

_CURRENT_LANGUAGE: Language = "en"


def normalize_language(raw: str | None) -> Language:
    """Normalize an arbitrary language code or label into ``'en'`` or ``'ru'``."""
    if isinstance(raw, str) and raw.strip().lower().startswith("ru"):
        return "ru"
    return "en"


def get_language() -> Language:
    """Return the active desktop UI language."""
    return _CURRENT_LANGUAGE


def set_language(lang: str) -> Language:
    """Set the active desktop UI language after normalization and return it."""
    global _CURRENT_LANGUAGE
    _CURRENT_LANGUAGE = normalize_language(lang)
    return _CURRENT_LANGUAGE


def tr(key: str, *, lang: Language | None = None, **kwargs: Any) -> str:
    """Translate ``key`` for ``lang`` (or active language) with English and key fallbacks."""
    target: Language = normalize_language(lang) if lang is not None else _CURRENT_LANGUAGE
    template = TRANSLATIONS[target].get(key)
    if template is None:
        template = TRANSLATIONS["en"].get(key, key)
    if kwargs:
        return template.format(**kwargs)
    return template


_EN: dict[str, str] = {
    # ------------------------------------------------------------------
    # Common / Shared
    # ------------------------------------------------------------------
    "common.cancel": "Cancel",
    "common.save": "Save",
    "common.close": "Close",
    "common.delete": "Delete",
    "common.remove": "Remove",
    "common.edit": "Edit",
    "common.refresh": "Refresh",
    "common.error": "Error",
    "common.error_detail": "Error: {error}",
    "common.default": "Default",
    "common.none": "none",
    "common.all_files_filter": "All Files (*)",
    "common.language_label": "Interface Language:",
    "common.language_name": "Interface Language",
    "common.language_tooltip": "Choose desktop UI language (applies immediately)",
    # ------------------------------------------------------------------
    # Modes, Reasoning Efforts, Workflow Strategies, Fix & Approval Policies
    # ------------------------------------------------------------------
    "mode.label": "Mode:",
    "mode.default": "Default",
    "mode.plan": "Plan",
    "mode.goal": "Goal",
    "mode.workflow": "Long-Horizon",
    "reasoning.low": "Low",
    "reasoning.medium": "Medium",
    "reasoning.high": "High",
    "reasoning.extra_high": "Extra High",
    "reasoning.low_code": "low",
    "reasoning.medium_code": "medium",
    "reasoning.high_code": "high",
    "reasoning.extra_high_code": "extra_high",
    "reasoning.off": "off",
    "reasoning.no_reasoning": "no reasoning",
    "reasoning.default_suffix": "{effort} (default)",
    "workflow.strategy.continuous": "Continuous (Compaction)",
    "workflow.strategy.ralph_loop": "Fresh Context (Ralph Loop)",
    "workflow.strategy.ralph_loop_long": "Fresh Context per Iteration (Ralph Loop)",
    "workflow.strategy.hierarchical_supervisor": "Supervisor + Ralph Workers",
    "workflow.fix_policy.delegate_fresh_worker": "Delegate fresh worker",
    "workflow.fix_policy.delegate_fresh_worker_long": "Delegate to fresh Worker",
    "workflow.fix_policy.supervisor_fixes": "Supervisor fixes",
    "workflow.fix_policy.supervisor_fixes_long": "Supervisor fixes directly",
    "workflow.fix_policy.hybrid": "Hybrid",
    "workflow.fix_policy.hybrid_long": "Hybrid (Worker retries, then Supervisor fixes)",
    "policy.wire_api.chat_completions": "chat_completions (OpenAI-compatible)",
    "policy.wire_api.responses": "responses (OpenAI Responses API)",
    "policy.approval.on_request": "on-request (Ask before mutating actions)",
    "policy.approval.never": "never (Run without approval prompts)",
    # ------------------------------------------------------------------
    # Main Window (window.py)
    # ------------------------------------------------------------------
    "window.title": "Codex Desktop",
    "window.settings_btn": "⚙ Settings",
    "window.settings_tooltip": "Configure API providers, keys, and defaults (Ctrl+,)",
    "window.theme_dark": "Theme: Dark",
    "window.theme_light": "Theme: Light",
    "window.tab.diff": "Diff",
    "window.tab.mission": "Mission",
    "window.tab.subagents": "Subagents",
    "window.tab.subagents_count": "Subagents ({count})",
    "subagents.header": "Subagents ({count})",
    "subagents.active_one": "{n} running",
    "subagents.active_many": "{n} running",
    "subagents.refresh_tooltip": "Reload selected subagent activity",
    "subagents.placeholder_select": "Select a subagent above to view its live activity.",
    "subagents.empty": "No subagents have been used in this chat yet.",
    "subagents.status.running": "Running",
    "subagents.status.completed": "Completed",
    "subagents.status.failed": "Failed",
    "subagents.status.needs_approval": "Needs Approval",
    "subagents.section.prompt": "Task Prompt",
    "subagents.section.activity": "Activity",
    "subagents.section.reasoning": "Reasoning",
    "subagents.section.response": "Agent Response",
    "subagents.section.result": "Final Result",
    "subagents.section.error": "Error",
    "subagents.section.activity_empty": "Waiting for subagent activity...",
    "subagents.meta.worktree": "Worktree: {path}",
    "window.wf.strategy_label": "Strategy:",
    "window.wf.fix_policy_label": "Fix Policy:",
    "window.wf.verify_cmd_label": "Verify cmd:",
    "window.wf.verify_cmd_placeholder": "Optional shell check (e.g. pytest -q)",
    "window.wf.max_rounds_label": "Max rounds:",
    "window.wf.plan_gate": "Plan Gate",
    "window.wf.plan_gate_tooltip": "Require explicit plan approval before execution",
    "window.wf.worktree": "Worktree",
    "window.wf.worktree_tooltip": "Run autonomous workflow inside an isolated Git worktree",
    "window.wf.visual_qa": "Visual QA",
    "window.wf.visual_qa_tooltip": "Enable visual verification checks when available",
    "window.wf.queues_btn": "⚙ Queues...",
    "window.wf.queues_tooltip": "Configure workflow failover model queues & budgets",
    "window.wf.attach_ref_btn": "+ Ref",
    "window.wf.attach_ref_tooltip": "Attach a reference file into REFERENCES/",
    "window.provider_tooltip": "Provider pinned to this chat",
    "window.model_picker_tooltip": (
        "Provider: {provider}\n"
        "Model: {model}\n"
        "Context window: {ctx_window:,} tokens\n"
        "Reasoning: {reasoning}\n"
        "Click to switch provider, model, or reasoning mode"
    ),
    "window.model_menu.other_providers": "Other Providers",
    "window.model_menu.custom_model": "Custom model ID...",
    "window.model_menu.configure_models": "Configure provider models...",
    "window.custom_model.title": "Custom Model ID",
    "window.custom_model.prompt": "Enter model ID for provider '{provider}':",
    "window.status.ready": "Ready",
    "window.status.ready_thread": "Ready ({thread_id})",
    "window.status.ready_model": "Ready ({provider} / {model})",
    "window.status.context_format": "Context: %p%",
    "window.status.tokens_count": "{used:,} / {window:,} tokens",
    "window.status.tokens_tooltip_default": (
        "Click to configure Context Window & Auto-compact settings"
    ),
    "window.status.tokens_tooltip_detail": (
        "Current context window: {used:,} / {window:,} tokens ({pct}%)\n"
        "Auto-compact triggers at: {compact_pct}% ({compact_tokens:,} tokens)\n"
        "Session total billed: {in_tokens:,} in / {out_tokens:,} out\n"
        "Click to configure Context Window & Auto-compact"
    ),
    "window.status.pinned_model": "Pinned {provider} / {model}{effort_tag} to chat",
    "window.status.selected_model": "Selected {provider} / {model}{effort_tag}",
    "window.status.settings_updated": "Settings updated ({provider} / {model})",
    "window.status.starting_backend": "Starting backend...",
    "window.status.connected": "Connected ({provider} / {model})",
    "window.status.opened_project": "Opened project: {name}",
    "window.status.created_project": "Created project: {name}",
    "window.status.updated_project": "Updated project: {name}",
    "window.status.updated_project_folders": "Updated project: {name} ({count} folders)",
    "window.status.added_folder": "Added folder '{folder}' to {name} ({count} folders)",
    "window.status.removed_project": "Removed project: {name}",
    "window.status.yolo_enabled": "YOLO auto-approve enabled (all requests auto-approved)",
    "window.status.approval_prompts_enabled": "Approval prompts enabled",
    "window.status.regenerating": "Regenerating ({provider} / {model})...",
    "window.status.rerunning_edited": "Re-running edited prompt ({provider} / {model})...",
    "window.status.created_thread": "Created thread {thread_id}",
    "window.status.resuming_session": "Resuming session ({provider} / {model})...",
    "window.status.sending_prompt": "Sending prompt ({provider} / {model})...",
    "window.status.resuming": "Resuming ({provider} / {model})...",
    "window.status.working": "Working ({provider} / {model})...",
    "window.status.running_turn": "Running turn on {thread_id}...",
    "window.status.compacting": "Compacting conversation context...",
    "window.status.compacted": "Context compacted ({before} -> {after} tokens)",
    "window.status.compact_no_thread": "No active chat to compact",
    "window.status.compact_running": "Wait for the current turn to finish before compacting",
    "window.status.sending_steer": "Sending steering instruction: {preview}...",
    "window.status.steered": "Steered active turn on {thread_id}",
    "window.status.no_active_turn_steer": "No active turn to steer on {thread_id}",
    "window.status.approving_plan": "Approving workflow plan & starting execution...",
    "window.status.revising_plan": "Requesting workflow plan revision...",
    "window.status.pausing_workflow": "Pausing workflow...",
    "window.status.workflow_paused": "Workflow paused ({thread_id})",
    "window.status.resuming_workflow": "Resuming workflow...",
    "window.status.workflow_resumed": "Workflow resumed ({thread_id})",
    "window.status.cancelling_workflow": "Cancelling workflow...",
    "window.status.workflow_cancelled": "Workflow cancelled ({thread_id})",
    "window.status.rolling_back": "Rolling back workflow to {checkpoint_id}...",
    "window.status.rolled_back": "Rolled back workspace to checkpoint {checkpoint_id}",
    "window.status.rollback_failed": "Rollback failed for checkpoint {checkpoint_id}",
    "window.attach_ref.title": "Attach Workflow Reference",
    "window.status.attaching_ref": "Attaching reference: {name}...",
    "window.status.attached_ref": "Attached reference: {name}",
    "window.status.stopping_agent": "Stopping agent...",
    "window.status.interrupted": "Interrupted {thread_id}",
    "window.status.approval_resolved": "Approval {request_id}: {decision}",
    "window.status.approval_required": "Approval required: {summary}",
    "window.status.waiting_approval": "Waiting for your approval...",
    "window.fork.default_title": "{title} (fork)",
    "window.fork.chat_fallback": "Chat",
    "window.fork.cutoff_after": "Up to selected response ({item_id})",
    "window.fork.cutoff_before": "Before selected message ({item_id})",
    "window.status.forking_worktree": "Creating isolated Git worktree & forking session...",
    "window.status.forking": "Forking session...",
    "window.status.fork_failed": "Fork failed: {error}",
    "window.fork.failed_title": "Fork Session Failed",
    "window.status.forked_worktree": "Forked '{title}' into worktree '{worktree_id}'",
    "window.status.forked": "Forked session: {title}",
    "window.worktree.git_required_title": "Git Repository Required",
    "window.worktree.git_required_body": (
        "The selected folder is not a Git repository:\n{cwd}\n\n"
        "Initialize Git (`git init` + initial commit) to use isolated worktrees."
    ),
    "window.worktree.error_title": "Worktrees Error",
    "window.status.created_worktree_chat": "Created isolated worktree chat: {worktree_id}",
    "window.status.applying_worktree": "Applying worktree changes to main repository...",
    "window.status.apply_failed": "Apply failed: {error}",
    "window.worktree.apply_failed_title": "Apply Worktree Failed",
    "window.status.applied_files": "Applied {count} file(s) from worktree to main",
    "window.worktree.applied_title": "Changes Applied to Main",
    "window.worktree.applied_body": "Applied {count} file(s) cleanly:\n\n{summary}",
    "window.status.no_worktree_changes": "Worktree has no uncommitted changes to apply.",
    "window.worktree.no_changes_title": "No Changes",
    "window.worktree.no_changes_body": (
        "This isolated worktree has no uncommitted changes relative to its base HEAD."
    ),
    "window.status.worktree_conflict": "Worktree apply conflict — main repo untouched.",
    "window.worktree.conflict_title": "Merge / Apply Conflict",
    "window.worktree.conflict_body": (
        "Could not apply worktree changes cleanly (main repo was NOT modified):\n\n{detail}"
    ),
    "window.worktree.conflict_default": "git apply --check failed",
    "window.git.status_error": "Git status error: {error}",
    "window.commit.generating_detail": "Generating commit message ({provider} / {model})...",
    "window.commit.generating_short": "Generating commit message ({model})...",
    "window.commit.error": "Commit message error: {error}",
    "window.commit.ready": "Commit message ready.",
    "window.commit.generated": "Generated AI commit message.",
    "window.commit.committing": "Committing changes...",
    "window.commit.failed": "Commit failed: {error}",
    "window.commit.committed": "Committed {sha}: {subject}",
    # ------------------------------------------------------------------
    # Sidebar & Project Dialog (widgets/sidebar.py)
    # ------------------------------------------------------------------
    "sidebar.status.running": "▶ running",
    "sidebar.status.approval": "⚠ approval",
    "sidebar.status.error": "✖ error",
    "sidebar.status.idle": "● idle",
    "sidebar.project_dialog.title": "Project Properties",
    "sidebar.project_dialog.new_title": "New Project",
    "sidebar.project_dialog.edit_title": "Edit Project — {name}",
    "sidebar.project_dialog.name_label": "Project Name:",
    "sidebar.project_dialog.name_placeholder": "Project name (defaults to primary folder name)",
    "sidebar.project_dialog.folders_label": "Folders (first folder is the primary workspace root):",
    "sidebar.project_dialog.add_folder": "+ Add Folder...",
    "sidebar.project_dialog.set_primary": "Set Primary",
    "sidebar.project_dialog.remove_folder": "Remove Folder",
    "sidebar.project_dialog.default_name": "Project",
    "sidebar.project_dialog.primary_prefix": "[Primary] ",
    "sidebar.project_dialog.select_folder_title": "Select Project Folder",
    "sidebar.search_placeholder": "Search chats...",
    "sidebar.projects_header": "Projects",
    "sidebar.add_project_btn": "+ Project",
    "sidebar.add_project_tooltip": "Create a new project (choose name and folders)",
    "sidebar.edit_project_btn": "Edit",
    "sidebar.edit_project_tooltip": "Rename project or manage its folders",
    "sidebar.add_folder_btn": "+ Folder",
    "sidebar.add_folder_tooltip": "Add an additional folder to the selected project",
    "sidebar.delete_project_btn": "Delete",
    "sidebar.delete_project_tooltip": (
        "Remove selected project from sidebar (asks for confirmation; keeps files on disk)"
    ),
    "sidebar.chats_header": "Chats ({count})",
    "sidebar.show_all": "All",
    "sidebar.show_all_label": "Show all",
    "sidebar.show_all_tooltip": "Show chats from all projects",
    "sidebar.new_chat_btn": "+ New Chat",
    "sidebar.new_chat_plain": "New Chat",
    "sidebar.new_chat_default_title": "New chat",
    "sidebar.empty_chats": "No chats yet — click + New Chat",
    "sidebar.fork_btn": "⑂ Fork",
    "sidebar.fork_plain": "Fork",
    "sidebar.fork_tooltip": "Fork selected chat (in current directory or a new Git worktree)",
    "sidebar.worktrees_btn": "⎇ Worktrees",
    "sidebar.worktrees_plain": "Worktrees",
    "sidebar.worktrees_tooltip": (
        "Create, browse, apply-to-main, or delete isolated Git worktrees"
    ),
    "sidebar.extra_folders": "{folder}  (+{count} more)",
    "sidebar.tooltip.project": "Project: {name}",
    "sidebar.tooltip.primary": "Primary: {path}",
    "sidebar.tooltip.additional": "Additional: {path}",
    "sidebar.select_primary_folder": "Select Primary Project Folder",
    "sidebar.add_extra_folder_title": "Add Additional Folder to '{name}'",
    "sidebar.remove_project.title": "Remove Project",
    "sidebar.remove_project.body": (
        "Remove project '{name}' from the sidebar?\n\n"
        "Your files and chat history on disk will NOT be deleted."
    ),
    "sidebar.menu.edit_project": "Edit / Rename Project...",
    "sidebar.menu.add_folder": "Add Additional Folder...",
    "sidebar.menu.delete_project": "Delete Project...",
    "sidebar.menu.fork_chat": "⑂ Fork Chat...",
    "sidebar.menu.fork_worktree": "⎇ Fork into New Git Worktree...",
    # ------------------------------------------------------------------
    # Chat Panel (widgets/chat_panel.py)
    # ------------------------------------------------------------------
    "chat.no_active_chat": "No active chat",
    "chat.activity.turn_failed": "Agent turn failed",
    "chat.activity.error_short": "Error",
    "chat.activity.waiting_approval": "Waiting for your approval...",
    "chat.activity.working": "Agent is working...",
    "chat.activity.retry": "{elapsed} · retry",
    "chat.activity.idle": "{elapsed} · idle {secs}s",
    "chat.activity.idle_tooltip": "{status} (no output for {secs}s — stream watchdog active)",
    "chat.work.explored_one": "Explored {n} file",
    "chat.work.explored_many": "Explored {n} files",
    "chat.work.edited_one": "Edited {n} file",
    "chat.work.edited_many": "Edited {n} files",
    "chat.work.ran_one": "Ran {n} command",
    "chat.work.ran_many": "Ran {n} commands",
    "chat.work.subagent_one": "{n} subagent",
    "chat.work.subagent_many": "{n} subagents",
    "chat.work.workflow_update_one": "{n} workflow update",
    "chat.work.workflow_update_many": "{n} workflow updates",
    "chat.work.tool_call_one": "{n} tool call",
    "chat.work.tool_call_many": "{n} tool calls",
    "chat.work.web_search_one": "{n} web search",
    "chat.work.web_search_many": "{n} web searches",
    "chat.work.thought_one": "Thought",
    "chat.work.thought_many": "Thought ({n} steps)",
    "chat.work.completed_one": "Completed {n} step",
    "chat.work.completed_many": "Completed {n} steps",
    "chat.work.step_one": "step",
    "chat.work.step_many": "steps",
    "chat.work.working_one": "{icon} Working ({n} step)",
    "chat.work.working_many": "{icon} Working ({n} steps)",
    "chat.work.done_one": "{icon} {summary} ({n} step)  {chevron}",
    "chat.work.done_many": "{icon} {summary} ({n} steps)  {chevron}",
    "chat.work.worked_for": "Worked for {duration}",
    "chat.metrics.tok_per_sec": "~{tps:.1f} tok/s",
    "chat.metrics.interrupted": "interrupted",
    "chat.step.thinking": "Thinking...",
    "chat.step.reasoning": "Reasoning · {summary}",
    "chat.step.reasoning_plain": "Reasoning",
    "chat.step.command_output": "Command Output",
    "chat.step.exit_code": " (exit {code})",
    "chat.step.edited": "Edited {paths}",
    "chat.step.edited_plain": "Edited",
    "chat.step.read_plain": "Read",
    "chat.step.read_output": "Saved read_file output",
    "chat.step.files_fallback": "files",
    "chat.step.tool": "Tool: {name}",
    "chat.step.mcp": "MCP: {server}.{tool}",
    "chat.step.subagent": "Subagent: {role}",
    "chat.step.search": "Search: {query}",
    "chat.step.search_open": "Open page: {url}",
    "chat.step.search_find": "Find '{pattern}' in {url}",
    "chat.step.search_generic": "Web search",
    "chat.step.compacted": "Compacted context ({before} -> {after} tokens)",
    "chat.step.workflow": "Workflow [{phase}] · {summary}",
    "chat.step.commentary": "Commentary",
    "chat.step.followup": "Follow-up",
    "chat.step.continue": "Continue",
    "chat.step.steer": "Steer",
    "chat.step.generic": "Step",
    "chat.step.error_tooltip": "Error details:\n{error}",
    "chat.step.error_generic": "Step failed or was declined.",
    "chat.role.you": "You",
    "chat.role.codex": "Codex",
    "chat.role.plan": "Plan",
    "chat.role.event": "Event",
    "chat.role.error": "Error",
    "chat.role.transcript_user": "User",
    "chat.role.transcript_assistant": "Assistant",
    "chat.msg.save_and_run": "Save & Run",
    "chat.msg.copy_message": "Copy message",
    "chat.msg.edit_message": "Edit message (discards everything below)",
    "chat.msg.regenerate": "Regenerate response",
    "chat.msg.copy_response": "Copy response",
    "chat.msg.copy_session": "Copy session up to here (prompts & final answers)",
    "chat.msg.fork_from_response": "Fork session from this response",
    "chat.msg.copied_message": "Copied message to clipboard",
    "chat.msg.copied_session": "Copied session up to selected response",
    "chat.approval.title": "Approval Required",
    "chat.approval.title_kind": "⚠ Approval Required — {kind}",
    "chat.approval.redirect_placeholder": "Optional redirect hint (e.g. alternative command)...",
    "chat.approval.redirect_btn": "Redirect",
    "chat.approval.allow_once": "Allow once",
    "chat.approval.allow_session": "Allow for session",
    "chat.approval.decline": "Decline",
    "chat.approval.cancel": "Cancel",
    "chat.plan_gate.title": "📋 Review & Approve Plan Before Autonomous Execution",
    "chat.plan_gate.feedback_placeholder": "Optional clarifications or requested plan edits...",
    "chat.plan_gate.approve_btn": "Approve & Start",
    "chat.plan_gate.revise_btn": "Revise Plan",
    "chat.plan_gate.cancel_btn": "Cancel",
    "chat.plan_gate.summary": "{count} milestone(s) · Strategy: {strategy}",
    "chat.plan_gate.questions_header": "Clarification questions:",
    "chat.fork_banner.with_title": "⑂ Forked from {title} ({parent_id})",
    "chat.fork_banner.id_only": "⑂ Forked from {parent_id}",
    "chat.fork_banner.tooltip": "Click to jump to parent chat",
    "chat.worktree_banner.label": "⎇ Isolated Git worktree: {name}",
    "chat.worktree_banner.apply_btn": "Apply to Main",
    "chat.worktree_banner.apply_tooltip": (
        "Apply changes from this isolated worktree back to the main repository"
    ),
    "chat.composer.placeholder": (
        "Ask Codex anything... (Enter to send, Shift+Enter for new line, @file)"
    ),
    "chat.composer.attach_tooltip": "Attach file or image",
    "chat.composer.attach_dialog_title": "Attach File or Image",
    "chat.composer.attach_dialog_filter": (
        "All Files (*);;Images (*.png *.jpg *.jpeg *.webp *.gif)"
    ),
    "chat.composer.attachments_label": "Attachments ({count}): {names}",
    "chat.composer.clear_attachments": "Clear Attachments",
    "chat.composer.yolo_off": "⚡ YOLO: OFF",
    "chat.composer.yolo_on": "⚡ YOLO: ON",
    "chat.composer.yolo_tooltip": (
        "Auto-approve all tool calls and shell commands without confirmation prompts"
    ),
    "chat.composer.steer_btn": "Steer",
    "chat.composer.steer_tooltip": "Send mid-turn steering instruction to running agent",
    "chat.composer.stop_tooltip": "Stop agent",
    "chat.composer.send_tooltip": "Send message (Enter)",
    "chat.composer.send_continue_tooltip": (
        "Send message — or click/Enter empty to continue session"
    ),
    "chat.inline_comment": (
        "Regarding `{file_path}` ({line_range}):\n```diff\n{selected_text}\n```\n"
    ),
    "chat.item.image": "[Image: {path}]",
    "chat.item.image_url": "[Image URL: {url}]",
    # ------------------------------------------------------------------
    # Diff Viewer (widgets/diff_viewer.py)
    # ------------------------------------------------------------------
    "preview.lines_range": " · lines {start}-{end}",
    "preview.no_diff": "(no textual diff available)",
    "preview.read_error": "Unable to open '{path}': {error}",
    "diff.header": "Changed Files ({count})",
    "diff.header_plain": "Changed Files",
    "diff.total_stats_tooltip": "Total lines added and removed across all changed files",
    "diff.refresh_tooltip": "Refresh changed files from Git",
    "diff.comment_btn": "Comment -> Chat",
    "diff.comment_tooltip": (
        "Insert the selected diff lines as an inline comment into the chat prompt"
    ),
    "diff.placeholder_select": "Select a modified file to inspect its diff.",
    "diff.placeholder_no_diff": "(no textual diff available)",
    "diff.truncated_lines": "... diff truncated — showing {shown} of {total} lines",
    "diff.truncated_large": "... diff truncated — file too large",
    "diff.truncated_line": "... diff truncated — line too long to display",
    "diff.commit.toggle": " Git Commit",
    "diff.commit.summary_placeholder": "Commit summary (or click ✨ to generate)",
    "diff.commit.generate_action": "Generate commit message with AI",
    "diff.commit.generate_tooltip": (
        "Generate commit summary and description from changes using the active model"
    ),
    "diff.commit.description_placeholder": "Description (optional)",
    "diff.commit.ai_btn": "✨ AI Message",
    "diff.commit.ai_btn_tooltip": (
        "Generate commit summary and description with the configured AI agent"
    ),
    "diff.commit.btn": "Commit",
    "diff.commit.btn_one": "Commit ({count} file)",
    "diff.commit.btn_many": "Commit ({count} files)",
    "diff.commit.generating_default": "Generating commit message...",
    # ------------------------------------------------------------------
    # Mission Inspector (widgets/mission_panel.py)
    # ------------------------------------------------------------------
    "mission.empty_state": (
        "No active Long-Horizon workflow on this chat.\n"
        "Switch mode to 'Long-Horizon' and send a goal to start."
    ),
    "mission.untitled_goal": "(Untitled workflow goal)",
    "mission.active_role_target": "Active: {role} · {target}",
    "mission.active_single": "Active: {value}",
    "mission.active_none": "Active: —",
    "mission.iteration": "Iter {current} / {max}",
    "mission.strategy_line": "Strategy: {strategy} · Fix policy: {policy}",
    "mission.failover_banner": "⚠ Failover ({count}): {latest}",
    "mission.pause_btn": "Pause",
    "mission.pause_tooltip": "Pause the active workflow after the current step",
    "mission.resume_btn": "Resume",
    "mission.resume_tooltip": "Resume a paused workflow",
    "mission.stop_btn": "Stop",
    "mission.stop_tooltip": "Cancel and stop the workflow",
    "mission.attach_ref_btn": "+ Reference",
    "mission.attach_ref_tooltip": "Attach a reference file or document to this workflow",
    "mission.milestones_header": "Milestones: {passed} / {total} passed",
    "mission.milestones_tooltip": "Milestone progress from PLAN.json",
    "mission.milestone_entry": "{icon} [{id}] {title} ({role}, attempts: {attempts})",
    "mission.milestone.acceptance_criteria": "Acceptance criteria:",
    "mission.milestone.verify_commands": "Verify commands:",
    "mission.milestone.notes": "Notes: {notes}",
    "mission.reviews_title": "Evaluator Verdicts (REVIEW.json)",
    "mission.reviews_empty": "No evaluator verdicts yet.",
    "mission.issue.criterion": "Criterion: {value}",
    "mission.issue.expected": "Expected: {value}",
    "mission.issue.actual": "Actual: {value}",
    "mission.issue.verification": "Verification: {value}",
    "mission.checkpoints_title": "Checkpoints (Best-of-N Rollback)",
    "mission.checkpoint.best_prefix": "★ BEST ",
    "mission.checkpoint.global": "global",
    "mission.checkpoint.entry": "{prefix}iter {iteration} · {milestone} · score {score}",
    "mission.checkpoint.id": "Checkpoint: {id}",
    "mission.checkpoint.best_status": "Status: Best-of-N checkpoint",
    "mission.checkpoint.iteration": "Iteration: {iteration}",
    "mission.checkpoint.milestone": "Milestone: {milestone}",
    "mission.checkpoint.score": "Score: {score}/100",
    "mission.checkpoint.summary": "Summary: {summary}",
    "mission.rollback_btn": "Rollback to Selected",
    "mission.rollback_tooltip": "Restore the workspace to the selected checkpoint",
    "mission.refs_artifacts_title": "References & Artifacts",
    "mission.refs_artifacts_body": (
        "References ({ref_count}): {refs}\nArtifacts ({art_count}): {arts}"
    ),
    "mission.tooltip.references": "References:",
    "mission.tooltip.artifacts": "Artifacts:",
    # ------------------------------------------------------------------
    # Fork & Worktree Dialogs (widgets/worktree_dialog.py)
    # ------------------------------------------------------------------
    "fork_dialog.title": "Fork Session",
    "fork_dialog.branching_point": "⑂ Branching point: {label}",
    "fork_dialog.chat_title_label": "Chat Title:",
    "fork_dialog.chat_title_placeholder": "Forked chat title",
    "fork_dialog.checkout_group": "Workspace / Checkout",
    "fork_dialog.current_checkout_radio": "Use current working directory (same files)",
    "fork_dialog.new_worktree_radio": "Create new isolated Git worktree (detached HEAD)",
    "fork_dialog.base_ref_label": "Base Ref:",
    "fork_dialog.base_ref_placeholder": "HEAD, main, branch, or commit SHA",
    "fork_dialog.worktree_name_label": "Worktree Name:",
    "fork_dialog.worktree_name_placeholder": "Optional (auto-generated if empty)",
    "fork_dialog.not_git_note": (
        "Current project is not a Git repository; isolated worktree requires Git."
    ),
    "fork_dialog.ok_btn": "Fork Session",
    "worktree_dialog.title": "Git Worktrees — {name}",
    "worktree_dialog.create_group": "Create Alternative Git Worktree",
    "worktree_dialog.base_label": "Base:",
    "worktree_dialog.name_label": "Name:",
    "worktree_dialog.name_placeholder": "Optional (e.g. experiment-ai)",
    "worktree_dialog.create_btn": "+ New Worktree Chat",
    "worktree_dialog.list_label": "Managed Worktrees for This Project:",
    "worktree_dialog.open_chat_btn": "Open Chat",
    "worktree_dialog.apply_btn": "Apply to Main",
    "worktree_dialog.apply_tooltip": "Apply uncommitted changes from this worktree to main repo",
    "worktree_dialog.copy_path_btn": "Copy Path",
    "worktree_dialog.delete_btn": "Delete",
    "worktree_dialog.close_btn": "Close",
    "worktree_dialog.empty_list": "No managed worktrees yet — create one above",
    "worktree_dialog.unbound": "(unbound)",
    "worktree_dialog.item_label": (
        "⎇ {id}   [{base_ref} @ {sha}]   •   Chat: {owner}\n    {path}"
    ),
    "worktree_dialog.status.creating": "Creating isolated worktree from {base_ref}...",
    "worktree_dialog.status.copied_path": "Copied path: {path}",
    "worktree_dialog.status.applying": "Applying changes from {id} to main repository...",
    "worktree_dialog.status.applied": "Applied {count} file(s) to main: {files}",
    "worktree_dialog.status.no_changes": "No changes to apply from this worktree.",
    "worktree_dialog.status.conflict": "Conflict — nothing applied: {detail}",
    "worktree_dialog.status.patch_failed": "patch failed",
    "worktree_dialog.status.apply_failed": "Apply failed: {error}",
    "worktree_dialog.delete_confirm.title": "Delete Worktree",
    "worktree_dialog.delete_confirm.body": (
        "Delete isolated worktree '{id}'?\n\n"
        "Chat history is preserved, but uncommitted files in this worktree will be removed."
    ),
    "worktree_dialog.force_delete.title": "Worktree Has Uncommitted Changes",
    "worktree_dialog.force_delete.body": (
        "Worktree '{id}' could not be cleanly removed:\n{error}\n\nForce delete anyway?"
    ),
    "worktree_dialog.status.delete_cancelled": "Delete cancelled.",
    "worktree_dialog.status.deleted": "Deleted worktree '{id}' (chat history preserved).",
    "worktree_dialog.status.delete_failed": "Delete failed: {error}",
    # ------------------------------------------------------------------
    # Settings Dialog (widgets/settings_dialog.py)
    # ------------------------------------------------------------------
    "settings.title": "Settings — API Providers, Skills & Defaults",
    "settings.tab.providers": "API Providers",
    "settings.tab.general": "General Defaults",
    "settings.tab.skills": "Skills",
    "settings.tab.workflow": "Workflow & Failover",
    "settings.providers.list_header": "Configured Providers",
    "settings.providers.add_preset": "+ Add Preset",
    "settings.providers.add_custom": "+ Add Custom",
    "settings.providers.delete": "Delete",
    "settings.providers.id_label": "Provider ID:",
    "settings.providers.id_placeholder": "e.g. openrouter, llama-cpp, my-server",
    "settings.providers.name_label": "Display Name:",
    "settings.providers.name_placeholder": "Display name",
    "settings.providers.base_url_label": "Base URL:",
    "settings.providers.wire_api_label": "Wire API:",
    "settings.providers.api_key_label": "API Key:",
    "settings.providers.api_key_placeholder": "Stored securely in OS keyring (never config.toml)",
    "settings.providers.show_key": "Show",
    "settings.providers.clear_key": "Clear Saved Key",
    "settings.providers.key_status.not_set": "Key status: not set",
    "settings.providers.key_status.pending": "Key status: pending save (will store in keyring)",
    "settings.providers.key_status.cleared": "Key status: cleared (will remove from keyring)",
    "settings.providers.key_status.keyring": "Key status: saved in keyring",
    "settings.providers.key_status.env": "Key status: env ({env_name})",
    "settings.providers.api_key_env_label": "API Key Env Var:",
    "settings.providers.require_api_key": "Require API key before sending requests",
    "settings.providers.show_in_chat": "Show in chat",
    "settings.providers.show_in_chat_tooltip": (
        "Display this provider in the chat dropdown and model picker "
        "(uncheck for background/failover or non-chat providers)."
    ),
    "settings.providers.hidden_tag": "hidden",
    "settings.providers.delete_tooltip": (
        "Delete selected provider (at least one provider must remain)."
    ),
    "settings.providers.timeout_label": "Timeout:",
    "settings.providers.seconds_suffix": " s",
    "settings.providers.stream_idle_timeout_label": "Stream Idle Timeout:",
    "settings.providers.stream_idle_timeout_tooltip": (
        "Per-chunk SSE hang watchdog timeout (Codex stream_idle_timeout): "
        "if no tokens/events arrive for this duration, the stalled stream is aborted "
        "and automatically retried."
    ),
    "settings.providers.stream_max_retries_label": "Stream Max Retries:",
    "settings.providers.retries_suffix": " retries",
    "settings.providers.stream_max_retries_tooltip": (
        "Maximum automatic reconnect attempts with exponential backoff when a model "
        "stream stalls or disconnects (0 disables retries)."
    ),
    "settings.providers.context_window_label": "Context Window:",
    "settings.providers.tokens_suffix": " tokens",
    "settings.providers.context_window_default_text": "Default (General Defaults)",
    "settings.providers.context_window_tooltip": (
        "Override the context window for this provider (0 = use General Defaults)"
    ),
    "settings.providers.max_sessions_label": "Max Concurrent Sessions:",
    "settings.providers.sessions_suffix": " sessions",
    "settings.providers.max_sessions_tooltip": (
        "Total concurrent LLM sessions allowed by this provider (1 main session + "
        "up to N-1 concurrent subagents)."
    ),
    "settings.providers.subagent_slots_zero": "-> 0 subagents (single session)",
    "settings.providers.subagent_slots_one": "-> up to 1 concurrent subagent",
    "settings.providers.subagent_slots_many": "-> up to {count} concurrent subagents",
    "settings.providers.capabilities_group": "Capabilities",
    "settings.providers.models_group": "Configured Models (Per-Model Context & Reasoning)",
    "settings.providers.add_model": "+ Add Model",
    "settings.providers.model_id_label": "Model ID:",
    "settings.providers.model_id_placeholder": "e.g. MiniMax-M3.1-Flash, gpt-5.3-codex",
    "settings.providers.model_display_name_label": "Display Name:",
    "settings.providers.model_display_name_placeholder": "Optional friendly display name",
    "settings.providers.model_context_window_label": "Model Context Window:",
    "settings.providers.model_context_window_inherit": "Inherit provider/default",
    "settings.providers.model_context_window_tooltip": (
        "Override the context window for this model (0 = inherit provider/default)"
    ),
    "settings.providers.model_reasoning_label": "Reasoning:",
    "settings.providers.model_supports_reasoning": "Supports reasoning",
    "settings.providers.model_default_label": "Default:",
    "settings.providers.model_allowed_modes_label": "Allowed Modes:",
    "settings.providers.model_unnamed": "(unnamed model)",
    "settings.providers.model_ctx_k": "{k}k ctx",
    "settings.providers.model_ctx_inherit": "inherit ctx",
    "settings.providers.model_reasoning_tag": "reasoning: {effort}",
    "settings.providers.probe_group": "Connection Test & Model Discovery",
    "settings.providers.test_connection_btn": "Test Connection & Fetch Models",
    "settings.providers.probe_not_tested": "Not tested yet",
    "settings.providers.probe_testing": "Testing {url} ...",
    "settings.providers.probe_no_provider": "No provider selected",
    "settings.providers.probe_connected_models": (
        "Connected — {count} model(s) found ({ms:.0f} ms)"
    ),
    "settings.providers.probe_connected_empty": (
        "Connected — no models reported ({ms:.0f} ms)"
    ),
    "settings.providers.probe_failed": "Connection failed: {detail}",
    "settings.providers.probe_unreachable": "Unable to reach endpoint",
    "settings.providers.probe_discovered_count": "{count} discovered model(s)",
    "settings.providers.discovered_placeholder": "No models fetched yet",
    "settings.providers.add_discovered_btn": "+ Add to Provider",
    "settings.providers.use_default_model_btn": "Use as Default Model",
    "settings.providers.default_set_status": "Default set to {provider} / {model}",
    "settings.general.ui_language_label": "Interface Language:",
    "settings.general.default_provider_label": "Default Provider:",
    "settings.general.default_model_label": "Default Model:",
    "settings.general.approval_policy_label": "Default Approval Policy:",
    "settings.general.reasoning_effort_label": "Default Reasoning Effort:",
    "settings.general.context_window_label": "Context Window:",
    "settings.general.auto_compact_label": "Auto-compact at:",
    "settings.general.auto_compact_tooltip": (
        "Automatically compact conversation history when token usage reaches this percentage"
    ),
    "settings.general.turn_step_limit_label": "Turn Step Limit:",
    "settings.general.steps_suffix": " steps",
    "settings.general.unlimited_iterations": "Unlimited",
    "settings.general.unlimited_iterations_tooltip": (
        "Allow the agent to run as many tool-call steps as needed until finished or stopped"
    ),
    "settings.general.diagnostics_label": "Diagnostics:",
    "settings.general.debug_logging": "Enable debug log file (~/.codex-py/desktop.log)",
    "settings.general.debug_logging_tooltip": (
        "Write application diagnostics and uncaught exceptions to desktop.log (off by default)"
    ),
    "settings.general.chat_storage_label": "Chat Storage:",
    "settings.general.chat_storage_placeholder": "Default: home directory ({path})",
    "settings.general.chat_storage_browse_btn": "Browse...",
    "settings.general.chat_storage_browse_title": "Select Chat Storage Folder",
    "settings.general.chat_storage_in_app_dir": "Store chats in application directory",
    "settings.general.chat_storage_in_app_dir_tooltip": (
        "Store chat sessions, SQLite index, and workflow state inside the application folder "
        "({path}) instead of the user home directory."
    ),
    "settings.general.chat_storage_active_path": "Active sessions folder: {path}",
    "settings.general.system_prompt_label": "System Prompt:",
    "settings.general.system_prompt_lang_label": "Prompt language:",
    "settings.general.system_prompt_lang_tooltip": (
        "Choose which language version of the system prompt is sent to the model. "
        "English and Russian edits are stored separately so switching never overwrites them."
    ),
    "settings.general.system_prompt_hint": (
        "Base instructions sent to the model at the start of every chat. "
        "Workspace path, OS/shell environment, AGENTS.md, and enabled skills are appended "
        "automatically."
    ),
    "settings.general.system_prompt_placeholder": "Enter custom system prompt instructions...",
    "settings.general.system_prompt_reset_btn": "Reset to Default",
    "settings.general.system_prompt_reset_tooltip": (
        "Restore the built-in default Codex system prompt"
    ),
    "settings.sandbox.group": "Sandbox Disk Access",
    "settings.sandbox.description": (
        "Strict sandbox isolation restricts agent tools to the active project workspace by "
        "default. Grant extra folders below only when needed (disk roots and sensitive "
        "credential folders like .ssh, .aws, and .gnupg are always blocked)."
    ),
    "settings.sandbox.access_ro": "Read-Only",
    "settings.sandbox.access_rw": "Read-Write",
    "settings.sandbox.badge_ro": "RO",
    "settings.sandbox.badge_rw": "RW",
    "settings.sandbox.entry_format": "[{mode}] {path}",
    "settings.sandbox.add_btn": "+ Add Folder...",
    "settings.sandbox.remove_btn": "Remove",
    "settings.sandbox.browse_title": "Select Folder to Grant Sandbox Access",
    "settings.sandbox.invalid_path_title": "Invalid Sandbox Path",
    "settings.sandbox.invalid_path_error": "Cannot grant path: {error}",
    "settings.sandbox.duplicate_path": "Path already granted (access updated): {path}",
    "settings.sandbox.empty_hint": (
        "No extra folders granted — agent tools are strictly limited to the active workspace."
    ),
    "settings.retention.group": "Session Retention (Opt-in Auto-Prune)",
    "settings.retention.enable_checkbox": "Enable automatic session cleanup",
    "settings.retention.enable_tooltip": (
        "Off by default — chat sessions are kept indefinitely unless you explicitly opt in."
    ),
    "settings.retention.days_label": "Keep sessions for:",
    "settings.retention.days_suffix": " days",
    "settings.retention.unlimited": "Unlimited",
    "settings.retention.max_sessions_label": "Max retained sessions:",
    "settings.retention.sessions_suffix": " sessions",
    "settings.retention.archived_only": "Archived sessions only",
    "settings.retention.archived_only_tooltip": (
        "Only prune archived sessions and never delete active/unarchived chats."
    ),
    "settings.retention.prune_now_btn": "Prune now...",
    "settings.retention.prune_now_tooltip": (
        "Preview and prune old sessions matching the retention settings above"
    ),
    "settings.retention.confirm_title": "Prune Old Sessions",
    "settings.retention.confirm_body": (
        "This will permanently delete {count} session(s) and free {bytes} bytes. Continue?"
    ),
    "settings.retention.result_summary": "Pruned {count} session(s) ({bytes} bytes freed).",
    "settings.retention.result_dry_run": (
        "Preview: {count} session(s) would be pruned ({bytes} bytes)."
    ),
    "settings.retention.result_none": "No sessions match the current retention policy.",
    "settings.skills.list_header": "Skills (check to enable)",
    "settings.skills.new_btn": "+ New Skill",
    "settings.skills.name_label": "Skill Name:",
    "settings.skills.name_placeholder": "e.g. my-deploy-skill (lowercase kebab-case)",
    "settings.skills.source_label": "Source:",
    "settings.skills.description_label": "Description:",
    "settings.skills.description_placeholder": (
        "Short summary shown to the agent in the skills index"
    ),
    "settings.skills.always_apply": (
        "Always active when enabled (inject automatically without /skill)"
    ),
    "settings.skills.body_label": "Instructions (SKILL.md body):",
    "settings.skills.body_placeholder": (
        "Markdown instructions executed by the agent when this skill is active."
    ),
    "settings.skills.save_btn": "Save Skill",
    "settings.skills.customize_btn": "Customize as User Skill",
    "settings.skills.copy_to_user_btn": "Copy to User Skill",
    "settings.skills.create_btn": "Create Skill",
    "settings.skills.reset_builtin_btn": "Reset to Built-in",
    "settings.skills.scope.user_override": "user override",
    "settings.skills.scope.builtin": "Built-in (bundled with codex-py)",
    "settings.skills.scope.user": "User ({path})",
    "settings.skills.scope.other": "{scope} ({path})",
    "settings.skills.scope.new_user": "New user skill (~/.codex-py/skills/<name>/SKILL.md)",
    "settings.skills.read_error": "(failed to read skill body: {error})",
    "settings.skills.create_hint": (
        "Fill in name, description, and instructions, then click Create Skill."
    ),
    "settings.skills.saved_status": "Saved: {path}",
    "settings.skills.reset_status": "Reset '{name}' to built-in definition.",
    "settings.skills.deleted_status": "Deleted skill '{name}'.",
    "settings.workflow.defaults_group": "Long-Horizon Workflow Defaults",
    "settings.workflow.context_strategy_label": "Context Strategy:",
    "settings.workflow.fix_policy_label": "Supervisor Remediation Policy:",
    "settings.workflow.require_approval": "Require human Plan & Spec approval before coding",
    "settings.workflow.use_worktree": "Run workflow in isolated Git worktree",
    "settings.workflow.parallel_worktrees": "Isolate Ralph Workers in per-worker worktrees",
    "settings.workflow.auto_checkpoint": (
        "Auto-checkpoint before each iteration (Best-of-N rollback)"
    ),
    "settings.workflow.visual_qa": "Enable Visual / E2E QA checks",
    "settings.workflow.max_iterations_label": "Max Iterations:",
    "settings.workflow.max_retries_label": "Max Worker Retries / Milestone:",
    "settings.workflow.stall_limit_label": "Stall Limit (stop if no progress):",
    "settings.workflow.verify_commands_label": "Default Verification Commands (one per line):",
    "settings.workflow.verify_commands_placeholder": "One command per line (e.g. pytest -q)",
    "settings.workflow.queues_group": (
        "Priority Failover Queues (Quota / Subscription / Rate-Limit Protection)"
    ),
    "settings.workflow.queues_hint": (
        "Targets are attempted in priority order (#1 first). Rate-limited or quota-exhausted "
        "targets enter cooldown and automatically fail over to the next enabled target."
    ),
    "settings.workflow.queue_tab.general": "General Failover",
    "settings.workflow.queue_tab.lead": "Lead / Strong (Planner & Supervisor)",
    "settings.workflow.queue_tab.worker": "Worker (Ralph)",
    "settings.workflow.queue_tab.evaluator": "Evaluator (QA)",
    "settings.queue.up_btn": "▲ Up",
    "settings.queue.down_btn": "▼ Down",
    "settings.queue.toggle_btn": "Toggle On/Off",
    "settings.queue.remove_btn": "Remove",
    "settings.queue.add_btn": "+ Add",
    "settings.queue.model_picker_placeholder": "Select saved model...",
    "settings.queue.effort_tooltip": "Optional reasoning effort override for this target",
    "settings.queue.cooldown_tooltip": (
        "Cooldown seconds after rate-limit / quota exhaustion before retrying this target"
    ),
    "settings.queue.status_on": "ON",
    "settings.queue.status_off": "OFF",
    "settings.queue.effort_default": "default",
    "settings.queue.entry_format": (
        "[{status}] #{num} {provider} / {model} [{effort}] (cooldown {cooldown}s)"
    ),
}

_RU: dict[str, str] = {
    # ------------------------------------------------------------------
    # Common / Shared
    # ------------------------------------------------------------------
    "common.cancel": "Отмена",
    "common.save": "Сохранить",
    "common.close": "Закрыть",
    "common.delete": "Удалить",
    "common.remove": "Удалить",
    "common.edit": "Изменить",
    "common.refresh": "Обновить",
    "common.error": "Ошибка",
    "common.error_detail": "Ошибка: {error}",
    "common.default": "По умолчанию",
    "common.none": "нет",
    "common.all_files_filter": "Все файлы (*)",
    "common.language_label": "Язык интерфейса:",
    "common.language_name": "Язык интерфейса",
    "common.language_tooltip": "Выберите язык интерфейса (применяется сразу)",
    # ------------------------------------------------------------------
    # Modes, Reasoning Efforts, Workflow Strategies, Fix & Approval Policies
    # ------------------------------------------------------------------
    "mode.label": "Режим:",
    "mode.default": "Обычный",
    "mode.plan": "План",
    "mode.goal": "Цель",
    "mode.workflow": "Долгая задача",
    "reasoning.low": "Низкий",
    "reasoning.medium": "Средний",
    "reasoning.high": "Высокий",
    "reasoning.extra_high": "Максимальный",
    "reasoning.low_code": "низкий",
    "reasoning.medium_code": "средний",
    "reasoning.high_code": "высокий",
    "reasoning.extra_high_code": "максимальный",
    "reasoning.off": "выкл.",
    "reasoning.no_reasoning": "без рассуждений",
    "reasoning.default_suffix": "{effort} (по умолчанию)",
    "workflow.strategy.continuous": "Непрерывный (сжатие)",
    "workflow.strategy.ralph_loop": "Свежий контекст (Ralph Loop)",
    "workflow.strategy.ralph_loop_long": "Свежий контекст на итерацию (Ralph Loop)",
    "workflow.strategy.hierarchical_supervisor": "Супервайзер + Ralph-воркеры",
    "workflow.fix_policy.delegate_fresh_worker": "Делегировать новому воркеру",
    "workflow.fix_policy.delegate_fresh_worker_long": "Делегировать новому воркеру",
    "workflow.fix_policy.supervisor_fixes": "Исправляет супервайзер",
    "workflow.fix_policy.supervisor_fixes_long": "Супервайзер исправляет напрямую",
    "workflow.fix_policy.hybrid": "Гибридный",
    "workflow.fix_policy.hybrid_long": "Гибридный (повторы воркера, затем супервайзер)",
    "policy.wire_api.chat_completions": "chat_completions (OpenAI-совместимый)",
    "policy.wire_api.responses": "responses (OpenAI Responses API)",
    "policy.approval.on_request": "on-request (спрашивать перед изменениями)",
    "policy.approval.never": "never (без запросов подтверждения)",
    # ------------------------------------------------------------------
    # Main Window (window.py)
    # ------------------------------------------------------------------
    "window.title": "Codex Desktop",
    "window.settings_btn": "⚙ Настройки",
    "window.settings_tooltip": (
        "Настройка API-провайдеров, ключей и параметров по умолчанию (Ctrl+,)"
    ),
    "window.theme_dark": "Тема: Тёмная",
    "window.theme_light": "Тема: Светлая",
    "window.tab.diff": "Изменения",
    "window.tab.mission": "Миссия",
    "window.tab.subagents": "Субагенты",
    "window.tab.subagents_count": "Субагенты ({count})",
    "subagents.header": "Субагенты ({count})",
    "subagents.active_one": "{n} активен",
    "subagents.active_many": "Активно: {n}",
    "subagents.refresh_tooltip": "Обновить активность выбранного субагента",
    "subagents.placeholder_select": "Выберите субагента выше, чтобы посмотреть его активность.",
    "subagents.empty": "В этом чате субагенты ещё не использовались.",
    "subagents.status.running": "Работает",
    "subagents.status.completed": "Завершён",
    "subagents.status.failed": "Ошибка",
    "subagents.status.needs_approval": "Ждёт одобрения",
    "subagents.section.prompt": "Задача",
    "subagents.section.activity": "Активность",
    "subagents.section.reasoning": "Рассуждение",
    "subagents.section.response": "Ответ субагента",
    "subagents.section.result": "Итоговый результат",
    "subagents.section.error": "Ошибка",
    "subagents.section.activity_empty": "Ожидание активности субагента...",
    "subagents.meta.worktree": "Ворктри: {path}",
    "window.wf.strategy_label": "Стратегия:",
    "window.wf.fix_policy_label": "Исправление:",
    "window.wf.verify_cmd_label": "Проверка:",
    "window.wf.verify_cmd_placeholder": "Команда проверки (напр. pytest -q)",
    "window.wf.max_rounds_label": "Макс. раундов:",
    "window.wf.plan_gate": "Проверка плана",
    "window.wf.plan_gate_tooltip": "Требовать явное утверждение плана перед выполнением",
    "window.wf.worktree": "Worktree",
    "window.wf.worktree_tooltip": "Запускать автономный workflow в изолированном Git worktree",
    "window.wf.visual_qa": "Визуальная QA",
    "window.wf.visual_qa_tooltip": "Включить визуальную проверку, когда доступно",
    "window.wf.queues_btn": "⚙ Очереди...",
    "window.wf.queues_tooltip": "Настроить очереди failover-моделей и лимиты workflow",
    "window.wf.attach_ref_btn": "+ Справка",
    "window.wf.attach_ref_tooltip": "Прикрепить справочный файл в REFERENCES/",
    "window.provider_tooltip": "Провайдер, закреплённый за этим чатом",
    "window.model_picker_tooltip": (
        "Провайдер: {provider}\n"
        "Модель: {model}\n"
        "Контекстное окно: {ctx_window:,} токенов\n"
        "Рассуждение: {reasoning}\n"
        "Нажмите, чтобы сменить провайдер, модель или режим рассуждения"
    ),
    "window.model_menu.other_providers": "Другие провайдеры",
    "window.model_menu.custom_model": "Свой ID модели...",
    "window.model_menu.configure_models": "Настроить модели провайдера...",
    "window.custom_model.title": "Свой ID модели",
    "window.custom_model.prompt": "Введите ID модели для провайдера «{provider}»:",
    "window.status.ready": "Готово",
    "window.status.ready_thread": "Готово ({thread_id})",
    "window.status.ready_model": "Готово ({provider} / {model})",
    "window.status.context_format": "Контекст: %p%",
    "window.status.tokens_count": "{used:,} / {window:,} токенов",
    "window.status.tokens_tooltip_default": (
        "Нажмите, чтобы настроить контекстное окно и автосжатие"
    ),
    "window.status.tokens_tooltip_detail": (
        "Текущее контекстное окно: {used:,} / {window:,} токенов ({pct}%)\n"
        "Автосжатие сработает при: {compact_pct}% ({compact_tokens:,} токенов)\n"
        "Всего за сессию: {in_tokens:,} вход / {out_tokens:,} выход\n"
        "Нажмите, чтобы настроить контекстное окно и автосжатие"
    ),
    "window.status.pinned_model": "Закреплено за чатом: {provider} / {model}{effort_tag}",
    "window.status.selected_model": "Выбрано: {provider} / {model}{effort_tag}",
    "window.status.settings_updated": "Настройки обновлены ({provider} / {model})",
    "window.status.starting_backend": "Запуск бэкенда...",
    "window.status.connected": "Подключено ({provider} / {model})",
    "window.status.opened_project": "Открыт проект: {name}",
    "window.status.created_project": "Создан проект: {name}",
    "window.status.updated_project": "Обновлён проект: {name}",
    "window.status.updated_project_folders": "Обновлён проект: {name} (папок: {count})",
    "window.status.added_folder": "Добавлена папка «{folder}» в {name} (папок: {count})",
    "window.status.removed_project": "Удалён проект: {name}",
    "window.status.yolo_enabled": (
        "Автоподтверждение YOLO включено (все запросы одобряются автоматически)"
    ),
    "window.status.approval_prompts_enabled": "Запросы подтверждения включены",
    "window.status.regenerating": "Повторная генерация ({provider} / {model})...",
    "window.status.rerunning_edited": (
        "Повторный запуск изменённого запроса ({provider} / {model})..."
    ),
    "window.status.created_thread": "Создан чат {thread_id}",
    "window.status.resuming_session": "Возобновление сессии ({provider} / {model})...",
    "window.status.sending_prompt": "Отправка запроса ({provider} / {model})...",
    "window.status.resuming": "Возобновление ({provider} / {model})...",
    "window.status.working": "В работе ({provider} / {model})...",
    "window.status.running_turn": "Выполняется ход в {thread_id}...",
    "window.status.compacting": "Сжатие контекста разговора...",
    "window.status.compacted": "Контекст сжат ({before} -> {after} токенов)",
    "window.status.compact_no_thread": "Нет активного чата для сжатия",
    "window.status.compact_running": "Дождитесь завершения текущего хода перед сжатием",
    "window.status.sending_steer": "Отправка корректировки: {preview}...",
    "window.status.steered": "Корректировка отправлена в {thread_id}",
    "window.status.no_active_turn_steer": "Нет активного хода для корректировки в {thread_id}",
    "window.status.approving_plan": "Утверждение плана и запуск выполнения...",
    "window.status.revising_plan": "Запрос доработки плана...",
    "window.status.pausing_workflow": "Приостановка workflow...",
    "window.status.workflow_paused": "Workflow на паузе ({thread_id})",
    "window.status.resuming_workflow": "Возобновление workflow...",
    "window.status.workflow_resumed": "Workflow возобновлён ({thread_id})",
    "window.status.cancelling_workflow": "Отмена workflow...",
    "window.status.workflow_cancelled": "Workflow отменён ({thread_id})",
    "window.status.rolling_back": "Откат workflow к {checkpoint_id}...",
    "window.status.rolled_back": (
        "Рабочее пространство откачено к контрольной точке {checkpoint_id}"
    ),
    "window.status.rollback_failed": "Не удалось откатить к контрольной точке {checkpoint_id}",
    "window.attach_ref.title": "Прикрепить справочный файл",
    "window.status.attaching_ref": "Прикрепление файла: {name}...",
    "window.status.attached_ref": "Прикреплён файл: {name}",
    "window.status.stopping_agent": "Остановка агента...",
    "window.status.interrupted": "Прервано: {thread_id}",
    "window.status.approval_resolved": "Решение {request_id}: {decision}",
    "window.status.approval_required": "Требуется подтверждение: {summary}",
    "window.status.waiting_approval": "Ожидание вашего подтверждения...",
    "window.fork.default_title": "{title} (форк)",
    "window.fork.chat_fallback": "Чат",
    "window.fork.cutoff_after": "До выбранного ответа ({item_id})",
    "window.fork.cutoff_before": "До выбранного сообщения ({item_id})",
    "window.status.forking_worktree": "Создание изолированного Git worktree и форка сессии...",
    "window.status.forking": "Создание форка сессии...",
    "window.status.fork_failed": "Ошибка форка: {error}",
    "window.fork.failed_title": "Ошибка создания форка",
    "window.status.forked_worktree": "Создан форк «{title}» в worktree «{worktree_id}»",
    "window.status.forked": "Создан форк сессии: {title}",
    "window.worktree.git_required_title": "Требуется Git-репозиторий",
    "window.worktree.git_required_body": (
        "Выбранная папка не является Git-репозиторием:\n{cwd}\n\n"
        "Инициализируйте Git (`git init` + первый коммит), "
        "чтобы использовать изолированные worktree."
    ),
    "window.worktree.error_title": "Ошибка Worktrees",
    "window.status.created_worktree_chat": "Создан чат в изолированном worktree: {worktree_id}",
    "window.status.applying_worktree": "Применение изменений из worktree в основной репозиторий...",
    "window.status.apply_failed": "Ошибка применения: {error}",
    "window.worktree.apply_failed_title": "Не удалось применить изменения worktree",
    "window.status.applied_files": "Применено файлов из worktree в основной репозиторий: {count}",
    "window.worktree.applied_title": "Изменения применены в основной репозиторий",
    "window.worktree.applied_body": "Успешно применено файлов ({count}):\n\n{summary}",
    "window.status.no_worktree_changes": "В worktree нет незакоммиченных изменений для применения.",
    "window.worktree.no_changes_title": "Нет изменений",
    "window.worktree.no_changes_body": (
        "В этом изолированном worktree нет незакоммиченных изменений относительно базового HEAD."
    ),
    "window.status.worktree_conflict": (
        "Конфликт при применении worktree — основной репозиторий не изменён."
    ),
    "window.worktree.conflict_title": "Конфликт применения изменений",
    "window.worktree.conflict_body": (
        "Не удалось чисто применить изменения из worktree "
        "(основной репозиторий НЕ изменён):\n\n{detail}"
    ),
    "window.worktree.conflict_default": "ошибка git apply --check",
    "window.git.status_error": "Ошибка git status: {error}",
    "window.commit.generating_detail": "Генерация сообщения коммита ({provider} / {model})...",
    "window.commit.generating_short": "Генерация сообщения коммита ({model})...",
    "window.commit.error": "Ошибка генерации коммита: {error}",
    "window.commit.ready": "Сообщение коммита готово.",
    "window.commit.generated": "AI-сообщение коммита сгенерировано.",
    "window.commit.committing": "Создание коммита...",
    "window.commit.failed": "Ошибка коммита: {error}",
    "window.commit.committed": "Закоммичено {sha}: {subject}",
    # ------------------------------------------------------------------
    # Sidebar & Project Dialog (widgets/sidebar.py)
    # ------------------------------------------------------------------
    "sidebar.status.running": "▶ работает",
    "sidebar.status.approval": "⚠ подтвержд.",
    "sidebar.status.error": "✖ ошибка",
    "sidebar.status.idle": "● ожидание",
    "sidebar.project_dialog.title": "Свойства проекта",
    "sidebar.project_dialog.new_title": "Новый проект",
    "sidebar.project_dialog.edit_title": "Изменить проект — {name}",
    "sidebar.project_dialog.name_label": "Название проекта:",
    "sidebar.project_dialog.name_placeholder": "Название проекта (по умолчанию имя главной папки)",
    "sidebar.project_dialog.folders_label": "Папки (первая папка — основной корень проекта):",
    "sidebar.project_dialog.add_folder": "+ Добавить папку...",
    "sidebar.project_dialog.set_primary": "Сделать главной",
    "sidebar.project_dialog.remove_folder": "Удалить папку",
    "sidebar.project_dialog.default_name": "Проект",
    "sidebar.project_dialog.primary_prefix": "[Главная] ",
    "sidebar.project_dialog.select_folder_title": "Выберите папку проекта",
    "sidebar.search_placeholder": "Поиск чатов...",
    "sidebar.projects_header": "Проекты",
    "sidebar.add_project_btn": "+ Проект",
    "sidebar.add_project_tooltip": "Создать новый проект (указать название и папки)",
    "sidebar.edit_project_btn": "Изменить",
    "sidebar.edit_project_tooltip": "Переименовать проект или управлять его папками",
    "sidebar.add_folder_btn": "+ Папка",
    "sidebar.add_folder_tooltip": "Добавить ещё одну папку к выбранному проекту",
    "sidebar.delete_project_btn": "Удалить",
    "sidebar.delete_project_tooltip": (
        "Убрать выбранный проект из списка (с подтверждением; файлы на диске не удаляются)"
    ),
    "sidebar.chats_header": "Чаты ({count})",
    "sidebar.show_all": "Все",
    "sidebar.show_all_label": "Показать все",
    "sidebar.show_all_tooltip": "Показать чаты из всех проектов",
    "sidebar.new_chat_btn": "+ Новый чат",
    "sidebar.new_chat_plain": "Новый чат",
    "sidebar.new_chat_default_title": "Новый чат",
    "sidebar.empty_chats": "Пока нет чатов — нажмите «+ Новый чат»",
    "sidebar.fork_btn": "⑂ Форк",
    "sidebar.fork_plain": "Форк",
    "sidebar.fork_tooltip": (
        "Создать форк выбранного чата (в текущей папке или в новом Git worktree)"
    ),
    "sidebar.worktrees_btn": "⎇ Worktrees",
    "sidebar.worktrees_plain": "Worktrees",
    "sidebar.worktrees_tooltip": (
        "Создание, просмотр, применение и удаление изолированных Git worktree"
    ),
    "sidebar.extra_folders": "{folder}  (ещё +{count})",
    "sidebar.tooltip.project": "Проект: {name}",
    "sidebar.tooltip.primary": "Главная: {path}",
    "sidebar.tooltip.additional": "Дополнительная: {path}",
    "sidebar.select_primary_folder": "Выберите главную папку проекта",
    "sidebar.add_extra_folder_title": "Добавить папку в «{name}»",
    "sidebar.remove_project.title": "Удалить проект",
    "sidebar.remove_project.body": (
        "Убрать проект «{name}» из боковой панели?\n\n"
        "Файлы и история чатов на диске НЕ будут удалены."
    ),
    "sidebar.menu.edit_project": "Изменить / переименовать проект...",
    "sidebar.menu.add_folder": "Добавить папку...",
    "sidebar.menu.delete_project": "Удалить проект...",
    "sidebar.menu.fork_chat": "⑂ Форк чата...",
    "sidebar.menu.fork_worktree": "⎇ Форк в новый Git Worktree...",
    # ------------------------------------------------------------------
    # Chat Panel (widgets/chat_panel.py)
    # ------------------------------------------------------------------
    "chat.no_active_chat": "Нет активного чата",
    "chat.activity.turn_failed": "Ошибка выполнения хода",
    "chat.activity.error_short": "Ошибка",
    "chat.activity.waiting_approval": "Ожидание вашего подтверждения...",
    "chat.activity.working": "Агент работает...",
    "chat.activity.retry": "{elapsed} · повтор",
    "chat.activity.idle": "{elapsed} · пауза {secs} сек",
    "chat.activity.idle_tooltip": "{status} (нет ответа {secs} сек — активен контроль потока)",
    "chat.work.explored_one": "Изучен {n} файл",
    "chat.work.explored_many": "Изучено файлов: {n}",
    "chat.work.edited_one": "Изменён {n} файл",
    "chat.work.edited_many": "Изменено файлов: {n}",
    "chat.work.ran_one": "Выполнена {n} команда",
    "chat.work.ran_many": "Выполнено команд: {n}",
    "chat.work.subagent_one": "{n} субагент",
    "chat.work.subagent_many": "Субагентов: {n}",
    "chat.work.workflow_update_one": "{n} обновление workflow",
    "chat.work.workflow_update_many": "Обновлений workflow: {n}",
    "chat.work.tool_call_one": "{n} вызов инструмента",
    "chat.work.tool_call_many": "Вызовов инструментов: {n}",
    "chat.work.web_search_one": "{n} веб-поиск",
    "chat.work.web_search_many": "Веб-поисков: {n}",
    "chat.work.thought_one": "Размышление",
    "chat.work.thought_many": "Размышления (шагов: {n})",
    "chat.work.completed_one": "Выполнен {n} шаг",
    "chat.work.completed_many": "Выполнено шагов: {n}",
    "chat.work.step_one": "шаг",
    "chat.work.step_many": "шаг.",
    "chat.work.working_one": "{icon} Работает ({n} шаг)",
    "chat.work.working_many": "{icon} Работает (шагов: {n})",
    "chat.work.done_one": "{icon} {summary} ({n} шаг)  {chevron}",
    "chat.work.done_many": "{icon} {summary} (шагов: {n})  {chevron}",
    "chat.work.worked_for": "Работа заняла {duration}",
    "chat.metrics.tok_per_sec": "~{tps:.1f} ток/сек",
    "chat.metrics.interrupted": "прервано",
    "chat.step.thinking": "Думает...",
    "chat.step.reasoning": "Рассуждение · {summary}",
    "chat.step.reasoning_plain": "Рассуждение",
    "chat.step.command_output": "Вывод команды",
    "chat.step.exit_code": " (код {code})",
    "chat.step.edited": "Изменено: {paths}",
    "chat.step.edited_plain": "Изменено",
    "chat.step.read_plain": "Прочитано",
    "chat.step.read_output": "Сохранённый вывод read_file",
    "chat.step.files_fallback": "файлы",
    "chat.step.tool": "Инструмент: {name}",
    "chat.step.mcp": "MCP: {server}.{tool}",
    "chat.step.subagent": "Субагент: {role}",
    "chat.step.search": "Поиск: {query}",
    "chat.step.search_open": "Открыта страница: {url}",
    "chat.step.search_find": "Поиск «{pattern}» на {url}",
    "chat.step.search_generic": "Поиск в интернете",
    "chat.step.compacted": "Сжат контекст ({before} -> {after} токенов)",
    "chat.step.workflow": "Workflow [{phase}] · {summary}",
    "chat.step.commentary": "Комментарий",
    "chat.step.followup": "Уточнение",
    "chat.step.continue": "Продолжить",
    "chat.step.steer": "Скорректировать",
    "chat.step.generic": "Шаг",
    "chat.step.error_tooltip": "Подробности ошибки:\n{error}",
    "chat.step.error_generic": "Шаг завершился ошибкой или был отклонён.",
    "chat.role.you": "Вы",
    "chat.role.codex": "Codex",
    "chat.role.plan": "План",
    "chat.role.event": "Событие",
    "chat.role.error": "Ошибка",
    "chat.role.transcript_user": "Пользователь",
    "chat.role.transcript_assistant": "Ассистент",
    "chat.msg.save_and_run": "Сохранить и запустить",
    "chat.msg.copy_message": "Скопировать сообщение",
    "chat.msg.edit_message": "Изменить сообщение (удалит всё ниже)",
    "chat.msg.regenerate": "Перегенерировать ответ",
    "chat.msg.copy_response": "Скопировать ответ",
    "chat.msg.copy_session": "Скопировать диалог до этого места (запросы и итоговые ответы)",
    "chat.msg.fork_from_response": "Создать форк сессии от этого ответа",
    "chat.msg.copied_message": "Сообщение скопировано в буфер обмена",
    "chat.msg.copied_session": "Диалог до выбранного ответа скопирован",
    "chat.approval.title": "Требуется подтверждение",
    "chat.approval.title_kind": "⚠ Требуется подтверждение — {kind}",
    "chat.approval.redirect_placeholder": (
        "Подсказка для перенаправления (напр. альтернативная команда)..."
    ),
    "chat.approval.redirect_btn": "Перенаправить",
    "chat.approval.allow_once": "Разрешить один раз",
    "chat.approval.allow_session": "Разрешить на сессию",
    "chat.approval.decline": "Отклонить",
    "chat.approval.cancel": "Отмена",
    "chat.plan_gate.title": "📋 Проверьте и утвердите план перед автономным выполнением",
    "chat.plan_gate.feedback_placeholder": (
        "Уточнения или пожелания по доработке плана (необязательно)..."
    ),
    "chat.plan_gate.approve_btn": "Утвердить и запустить",
    "chat.plan_gate.revise_btn": "Доработать план",
    "chat.plan_gate.cancel_btn": "Отмена",
    "chat.plan_gate.summary": "Этапов: {count} · Стратегия: {strategy}",
    "chat.plan_gate.questions_header": "Уточняющие вопросы:",
    "chat.fork_banner.with_title": "⑂ Форк от «{title}» ({parent_id})",
    "chat.fork_banner.id_only": "⑂ Форк от {parent_id}",
    "chat.fork_banner.tooltip": "Нажмите, чтобы перейти к родительскому чату",
    "chat.worktree_banner.label": "⎇ Изолированный Git worktree: {name}",
    "chat.worktree_banner.apply_btn": "Применить в основной",
    "chat.worktree_banner.apply_tooltip": (
        "Применить изменения из этого изолированного worktree в основной репозиторий"
    ),
    "chat.composer.placeholder": (
        "Спросите Codex о чём угодно... (Enter — отправить, Shift+Enter — новая строка, @файл)"
    ),
    "chat.composer.attach_tooltip": "Прикрепить файл или изображение",
    "chat.composer.attach_dialog_title": "Прикрепить файл или изображение",
    "chat.composer.attach_dialog_filter": (
        "Все файлы (*);;Изображения (*.png *.jpg *.jpeg *.webp *.gif)"
    ),
    "chat.composer.attachments_label": "Вложения ({count}): {names}",
    "chat.composer.clear_attachments": "Очистить вложения",
    "chat.composer.yolo_off": "⚡ YOLO: ВЫКЛ",
    "chat.composer.yolo_on": "⚡ YOLO: ВКЛ",
    "chat.composer.yolo_tooltip": (
        "Автоматически одобрять все вызовы инструментов и команды без подтверждения"
    ),
    "chat.composer.steer_btn": "Скорректировать",
    "chat.composer.steer_tooltip": "Отправить корректирующую инструкцию работающему агенту",
    "chat.composer.stop_tooltip": "Остановить агента",
    "chat.composer.send_tooltip": "Отправить сообщение (Enter)",
    "chat.composer.send_continue_tooltip": (
        "Отправить сообщение — или нажмите Enter с пустым полем для продолжения"
    ),
    "chat.inline_comment": (
        "По файлу `{file_path}` ({line_range}):\n```diff\n{selected_text}\n```\n"
    ),
    "chat.item.image": "[Изображение: {path}]",
    "chat.item.image_url": "[URL изображения: {url}]",
    # ------------------------------------------------------------------
    # Diff Viewer (widgets/diff_viewer.py)
    # ------------------------------------------------------------------
    "preview.lines_range": " · строки {start}-{end}",
    "preview.no_diff": "(текстовый diff недоступен)",
    "preview.read_error": "Не удалось открыть «{path}»: {error}",
    "diff.header": "Изменённые файлы ({count})",
    "diff.header_plain": "Изменённые файлы",
    "diff.total_stats_tooltip": "Всего добавлено и удалено строк по всем изменённым файлам",
    "diff.refresh_tooltip": "Обновить список изменённых файлов из Git",
    "diff.comment_btn": "Комментарий -> Чат",
    "diff.comment_tooltip": (
        "Вставить выбранные строки diff как комментарий в поле ввода чата"
    ),
    "diff.placeholder_select": "Выберите изменённый файл для просмотра diff.",
    "diff.placeholder_no_diff": "(текстовый diff недоступен)",
    "diff.truncated_lines": "... diff сокращён — показано {shown} из {total} строк",
    "diff.truncated_large": "... diff сокращён — файл слишком большой",
    "diff.truncated_line": "... diff сокращён — строка слишком длинная для отображения",
    "diff.commit.toggle": " Git-коммит",
    "diff.commit.summary_placeholder": "Заголовок коммита (или нажмите ✨ для генерации)",
    "diff.commit.generate_action": "Сгенерировать сообщение коммита с помощью AI",
    "diff.commit.generate_tooltip": (
        "Сгенерировать заголовок и описание коммита по изменениям с помощью активной модели"
    ),
    "diff.commit.description_placeholder": "Описание (необязательно)",
    "diff.commit.ai_btn": "✨ AI-сообщение",
    "diff.commit.ai_btn_tooltip": (
        "Сгенерировать заголовок и описание коммита с помощью настроенного AI-агента"
    ),
    "diff.commit.btn": "Коммит",
    "diff.commit.btn_one": "Коммит ({count} файл)",
    "diff.commit.btn_many": "Коммит (файлов: {count})",
    "diff.commit.generating_default": "Генерация сообщения коммита...",
    # ------------------------------------------------------------------
    # Mission Inspector (widgets/mission_panel.py)
    # ------------------------------------------------------------------
    "mission.empty_state": (
        "В этом чате нет активной долгой задачи.\n"
        "Переключите режим на «Долгая задача» и отправьте цель для запуска."
    ),
    "mission.untitled_goal": "(Цель без названия)",
    "mission.active_role_target": "Активно: {role} · {target}",
    "mission.active_single": "Активно: {value}",
    "mission.active_none": "Активно: —",
    "mission.iteration": "Итерация {current} / {max}",
    "mission.strategy_line": "Стратегия: {strategy} · Исправление: {policy}",
    "mission.failover_banner": "⚠ Failover ({count}): {latest}",
    "mission.pause_btn": "Пауза",
    "mission.pause_tooltip": "Приостановить активный workflow после текущего шага",
    "mission.resume_btn": "Продолжить",
    "mission.resume_tooltip": "Возобновить приостановленный workflow",
    "mission.stop_btn": "Стоп",
    "mission.stop_tooltip": "Отменить и остановить workflow",
    "mission.attach_ref_btn": "+ Справка",
    "mission.attach_ref_tooltip": "Прикрепить справочный файл или документ к этому workflow",
    "mission.milestones_header": "Этапы: {passed} / {total} пройдено",
    "mission.milestones_tooltip": "Прогресс этапов из PLAN.json",
    "mission.milestone_entry": "{icon} [{id}] {title} ({role}, попыток: {attempts})",
    "mission.milestone.acceptance_criteria": "Критерии приёмки:",
    "mission.milestone.verify_commands": "Команды проверки:",
    "mission.milestone.notes": "Заметки: {notes}",
    "mission.reviews_title": "Вердикты оценки (REVIEW.json)",
    "mission.reviews_empty": "Вердиктов оценки пока нет.",
    "mission.issue.criterion": "Критерий: {value}",
    "mission.issue.expected": "Ожидалось: {value}",
    "mission.issue.actual": "Фактически: {value}",
    "mission.issue.verification": "Проверка: {value}",
    "mission.checkpoints_title": "Контрольные точки (откат Best-of-N)",
    "mission.checkpoint.best_prefix": "★ ЛУЧШАЯ ",
    "mission.checkpoint.global": "общая",
    "mission.checkpoint.entry": "{prefix}итер. {iteration} · {milestone} · балл {score}",
    "mission.checkpoint.id": "Контрольная точка: {id}",
    "mission.checkpoint.best_status": "Статус: лучшая контрольная точка (Best-of-N)",
    "mission.checkpoint.iteration": "Итерация: {iteration}",
    "mission.checkpoint.milestone": "Этап: {milestone}",
    "mission.checkpoint.score": "Балл: {score}/100",
    "mission.checkpoint.summary": "Сводка: {summary}",
    "mission.rollback_btn": "Откатить к выбранной",
    "mission.rollback_tooltip": "Восстановить рабочее пространство до выбранной контрольной точки",
    "mission.refs_artifacts_title": "Справочные файлы и артефакты",
    "mission.refs_artifacts_body": (
        "Справочные файлы ({ref_count}): {refs}\nАртефакты ({art_count}): {arts}"
    ),
    "mission.tooltip.references": "Справочные файлы:",
    "mission.tooltip.artifacts": "Артефакты:",
    # ------------------------------------------------------------------
    # Fork & Worktree Dialogs (widgets/worktree_dialog.py)
    # ------------------------------------------------------------------
    "fork_dialog.title": "Форк сессии",
    "fork_dialog.branching_point": "⑂ Точка ветвления: {label}",
    "fork_dialog.chat_title_label": "Название чата:",
    "fork_dialog.chat_title_placeholder": "Название нового чата",
    "fork_dialog.checkout_group": "Рабочая область / Checkout",
    "fork_dialog.current_checkout_radio": "Использовать текущую рабочую папку (те же файлы)",
    "fork_dialog.new_worktree_radio": "Создать новый изолированный Git worktree (detached HEAD)",
    "fork_dialog.base_ref_label": "Базовый ref:",
    "fork_dialog.base_ref_placeholder": "HEAD, main, ветка или SHA коммита",
    "fork_dialog.worktree_name_label": "Имя worktree:",
    "fork_dialog.worktree_name_placeholder": "Необязательно (сгенерируется автоматически)",
    "fork_dialog.not_git_note": (
        "Текущий проект не является Git-репозиторием; для изолированного worktree нужен Git."
    ),
    "fork_dialog.ok_btn": "Создать форк",
    "worktree_dialog.title": "Git Worktrees — {name}",
    "worktree_dialog.create_group": "Создать альтернативный Git Worktree",
    "worktree_dialog.base_label": "База:",
    "worktree_dialog.name_label": "Имя:",
    "worktree_dialog.name_placeholder": "Необязательно (напр. experiment-ai)",
    "worktree_dialog.create_btn": "+ Новый чат в Worktree",
    "worktree_dialog.list_label": "Управляемые worktree для этого проекта:",
    "worktree_dialog.open_chat_btn": "Открыть чат",
    "worktree_dialog.apply_btn": "Применить в основной",
    "worktree_dialog.apply_tooltip": (
        "Применить незакоммиченные изменения из этого worktree в основной репозиторий"
    ),
    "worktree_dialog.copy_path_btn": "Скопировать путь",
    "worktree_dialog.delete_btn": "Удалить",
    "worktree_dialog.close_btn": "Закрыть",
    "worktree_dialog.empty_list": "Пока нет управляемых worktree — создайте выше",
    "worktree_dialog.unbound": "(не привязан)",
    "worktree_dialog.item_label": (
        "⎇ {id}   [{base_ref} @ {sha}]   •   Чат: {owner}\n    {path}"
    ),
    "worktree_dialog.status.creating": "Создание изолированного worktree от {base_ref}...",
    "worktree_dialog.status.copied_path": "Путь скопирован: {path}",
    "worktree_dialog.status.applying": "Применение изменений из {id} в основной репозиторий...",
    "worktree_dialog.status.applied": "Применено файлов ({count}) в основной репозиторий: {files}",
    "worktree_dialog.status.no_changes": "Нет изменений для применения из этого worktree.",
    "worktree_dialog.status.conflict": "Конфликт — ничего не применено: {detail}",
    "worktree_dialog.status.patch_failed": "ошибка патча",
    "worktree_dialog.status.apply_failed": "Ошибка применения: {error}",
    "worktree_dialog.delete_confirm.title": "Удалить Worktree",
    "worktree_dialog.delete_confirm.body": (
        "Удалить изолированный worktree «{id}»?\n\n"
        "История чата сохранится, но незакоммиченные файлы в этом worktree будут удалены."
    ),
    "worktree_dialog.force_delete.title": "В Worktree есть незакоммиченные изменения",
    "worktree_dialog.force_delete.body": (
        "Не удалось чисто удалить worktree «{id}»:\n{error}\n\nУдалить принудительно?"
    ),
    "worktree_dialog.status.delete_cancelled": "Удаление отменено.",
    "worktree_dialog.status.deleted": "Worktree «{id}» удалён (история чата сохранена).",
    "worktree_dialog.status.delete_failed": "Ошибка удаления: {error}",
    # ------------------------------------------------------------------
    # Settings Dialog (widgets/settings_dialog.py)
    # ------------------------------------------------------------------
    "settings.title": "Настройки — API-провайдеры, скиллы и параметры",
    "settings.tab.providers": "API-провайдеры",
    "settings.tab.general": "Общие настройки",
    "settings.tab.skills": "Скиллы",
    "settings.tab.workflow": "Workflow и Failover",
    "settings.providers.list_header": "Настроенные провайдеры",
    "settings.providers.add_preset": "+ Добавить пресет",
    "settings.providers.add_custom": "+ Добавить свой",
    "settings.providers.delete": "Удалить",
    "settings.providers.id_label": "ID провайдера:",
    "settings.providers.id_placeholder": "напр. openrouter, llama-cpp, my-server",
    "settings.providers.name_label": "Отображаемое имя:",
    "settings.providers.name_placeholder": "Отображаемое имя",
    "settings.providers.base_url_label": "Базовый URL:",
    "settings.providers.wire_api_label": "Протокол API:",
    "settings.providers.api_key_label": "API-ключ:",
    "settings.providers.api_key_placeholder": (
        "Хранится в системном хранилище ключей ОС (не в config.toml)"
    ),
    "settings.providers.show_key": "Показать",
    "settings.providers.clear_key": "Очистить ключ",
    "settings.providers.key_status.not_set": "Статус ключа: не задан",
    "settings.providers.key_status.pending": (
        "Статус ключа: ожидает сохранения (будет записан в хранилище)"
    ),
    "settings.providers.key_status.cleared": (
        "Статус ключа: очищен (будет удалён из хранилища)"
    ),
    "settings.providers.key_status.keyring": "Статус ключа: сохранён в хранилище",
    "settings.providers.key_status.env": "Статус ключа: переменная среды ({env_name})",
    "settings.providers.api_key_env_label": "Переменная среды ключа:",
    "settings.providers.require_api_key": "Требовать API-ключ перед отправкой запросов",
    "settings.providers.show_in_chat": "Отображать в чате",
    "settings.providers.show_in_chat_tooltip": (
        "Показывать этот провайдер в списке выбора и меню моделей в чате "
        "(снимите галочку для фоновых, failover или не-чатовых провайдеров)."
    ),
    "settings.providers.hidden_tag": "скрыт",
    "settings.providers.delete_tooltip": (
        "Удалить выбранный провайдер (должен остаться хотя бы один провайдер)."
    ),
    "settings.providers.timeout_label": "Таймаут:",
    "settings.providers.seconds_suffix": " сек",
    "settings.providers.stream_idle_timeout_label": "Таймаут простоя потока:",
    "settings.providers.stream_idle_timeout_tooltip": (
        "Таймаут ожидания следующего чанка SSE (stream_idle_timeout): "
        "если токены/события не приходят дольше указанного времени, зависший поток "
        "прерывается и автоматически перезапускается."
    ),
    "settings.providers.stream_max_retries_label": "Макс. повторов потока:",
    "settings.providers.retries_suffix": " повт.",
    "settings.providers.stream_max_retries_tooltip": (
        "Максимум автоматических переподключений с экспоненциальной задержкой "
        "при зависании или обрыве потока (0 — отключить повторы)."
    ),
    "settings.providers.context_window_label": "Контекстное окно:",
    "settings.providers.tokens_suffix": " токенов",
    "settings.providers.context_window_default_text": "По умолчанию (Общие настройки)",
    "settings.providers.context_window_tooltip": (
        "Переопределить контекстное окно для этого провайдера (0 = из общих настроек)"
    ),
    "settings.providers.max_sessions_label": "Макс. параллельных сессий:",
    "settings.providers.sessions_suffix": " сессий",
    "settings.providers.max_sessions_tooltip": (
        "Общее число одновременных LLM-сессий для этого провайдера "
        "(1 основная + до N-1 параллельных субагентов)."
    ),
    "settings.providers.subagent_slots_zero": "-> 0 субагентов (одна сессия)",
    "settings.providers.subagent_slots_one": "-> до 1 параллельного субагента",
    "settings.providers.subagent_slots_many": "-> до {count} параллельных субагентов",
    "settings.providers.capabilities_group": "Возможности",
    "settings.providers.models_group": "Настроенные модели (контекст и рассуждение)",
    "settings.providers.add_model": "+ Добавить модель",
    "settings.providers.model_id_label": "ID модели:",
    "settings.providers.model_id_placeholder": "напр. MiniMax-M3.1-Flash, gpt-5.3-codex",
    "settings.providers.model_display_name_label": "Отображаемое имя:",
    "settings.providers.model_display_name_placeholder": "Необязательное удобное название",
    "settings.providers.model_context_window_label": "Контекстное окно модели:",
    "settings.providers.model_context_window_inherit": "Наследовать от провайдера/общих",
    "settings.providers.model_context_window_tooltip": (
        "Переопределить контекстное окно для этой модели (0 = наследовать)"
    ),
    "settings.providers.model_reasoning_label": "Рассуждение:",
    "settings.providers.model_supports_reasoning": "Поддерживает рассуждение",
    "settings.providers.model_default_label": "По умолчанию:",
    "settings.providers.model_allowed_modes_label": "Доступные режимы:",
    "settings.providers.model_unnamed": "(модель без имени)",
    "settings.providers.model_ctx_k": "{k}k конт.",
    "settings.providers.model_ctx_inherit": "наслед. конт.",
    "settings.providers.model_reasoning_tag": "рассужд.: {effort}",
    "settings.providers.probe_group": "Проверка подключения и поиск моделей",
    "settings.providers.test_connection_btn": "Проверить и загрузить модели",
    "settings.providers.probe_not_tested": "Ещё не проверялось",
    "settings.providers.probe_testing": "Проверка {url} ...",
    "settings.providers.probe_no_provider": "Провайдер не выбран",
    "settings.providers.probe_connected_models": (
        "Подключено — найдено моделей: {count} ({ms:.0f} мс)"
    ),
    "settings.providers.probe_connected_empty": (
        "Подключено — список моделей пуст ({ms:.0f} мс)"
    ),
    "settings.providers.probe_failed": "Ошибка подключения: {detail}",
    "settings.providers.probe_unreachable": "Не удалось связаться с сервером",
    "settings.providers.probe_discovered_count": "Найдено моделей: {count}",
    "settings.providers.discovered_placeholder": "Модели ещё не загружены",
    "settings.providers.add_discovered_btn": "+ Добавить к провайдеру",
    "settings.providers.use_default_model_btn": "Сделать моделью по умолчанию",
    "settings.providers.default_set_status": "По умолчанию выбрано: {provider} / {model}",
    "settings.general.ui_language_label": "Язык интерфейса:",
    "settings.general.default_provider_label": "Провайдер по умолчанию:",
    "settings.general.default_model_label": "Модель по умолчанию:",
    "settings.general.approval_policy_label": "Политика подтверждений:",
    "settings.general.reasoning_effort_label": "Уровень рассуждений:",
    "settings.general.context_window_label": "Контекстное окно:",
    "settings.general.auto_compact_label": "Автосжатие при:",
    "settings.general.auto_compact_tooltip": (
        "Автоматически сжимать историю диалога при достижении указанного процента токенов"
    ),
    "settings.general.turn_step_limit_label": "Лимит шагов за ход:",
    "settings.general.steps_suffix": " шагов",
    "settings.general.unlimited_iterations": "Без лимита",
    "settings.general.unlimited_iterations_tooltip": (
        "Разрешить агенту выполнять неограниченное число шагов до завершения или остановки"
    ),
    "settings.general.diagnostics_label": "Диагностика:",
    "settings.general.debug_logging": "Включить файл отладочного лога (~/.codex-py/desktop.log)",
    "settings.general.debug_logging_tooltip": (
        "Записывать диагностику приложения и неперехваченные ошибки в desktop.log "
        "(по умолчанию выключено)"
    ),
    "settings.general.chat_storage_label": "Хранилище чатов:",
    "settings.general.chat_storage_placeholder": "По умолчанию: домашний каталог ({path})",
    "settings.general.chat_storage_browse_btn": "Обзор...",
    "settings.general.chat_storage_browse_title": "Выберите папку для хранения чатов",
    "settings.general.chat_storage_in_app_dir": "Хранить в каталоге с приложением",
    "settings.general.chat_storage_in_app_dir_tooltip": (
        "Хранить историю чатов, индекс SQLite и данные воркфлоу в каталоге с приложением "
        "({path}) вместо домашнего каталога пользователя."
    ),
    "settings.general.chat_storage_active_path": "Папка чатов: {path}",
    "settings.general.system_prompt_label": "Системный промт:",
    "settings.general.system_prompt_lang_label": "Язык промта:",
    "settings.general.system_prompt_lang_tooltip": (
        "Выберите языковую версию системного промта, которая отправляется модели. "
        "Русская и английская версии хранятся отдельно — переключение не затирает ваши правки."
    ),
    "settings.general.system_prompt_hint": (
        "Базовые инструкции, отправляемые модели в начале каждого чата. "
        "Путь проекта, ОС/шелл, AGENTS.md и активные скиллы добавляются автоматически."
    ),
    "settings.general.system_prompt_placeholder": "Введите свой системный промт...",
    "settings.general.system_prompt_reset_btn": "Сбросить по умолчанию",
    "settings.general.system_prompt_reset_tooltip": (
        "Восстановить стандартный системный промт Codex"
    ),
    "settings.sandbox.group": "Доступ песочницы к диску",
    "settings.sandbox.description": (
        "Строгая изоляция песочницы по умолчанию ограничивает доступ агента папкой "
        "активного проекта. Добавляйте дополнительные папки ниже только при необходимости "
        "(корни дисков и чувствительные каталоги .ssh, .aws, .gnupg всегда запрещены)."
    ),
    "settings.sandbox.access_ro": "Только чтение",
    "settings.sandbox.access_rw": "Чтение и запись",
    "settings.sandbox.badge_ro": "RO",
    "settings.sandbox.badge_rw": "RW",
    "settings.sandbox.entry_format": "[{mode}] {path}",
    "settings.sandbox.add_btn": "+ Добавить папку...",
    "settings.sandbox.remove_btn": "Удалить",
    "settings.sandbox.browse_title": "Выберите папку для доступа песочницы",
    "settings.sandbox.invalid_path_title": "Недопустимый путь песочницы",
    "settings.sandbox.invalid_path_error": "Невозможно выдать доступ к пути: {error}",
    "settings.sandbox.duplicate_path": "Путь уже добавлен (режим обновлён): {path}",
    "settings.sandbox.empty_hint": (
        "Дополнительные папки не добавлены — агент строго ограничен активным проектом."
    ),
    "settings.retention.group": "Хранение сессий (автоочистка по желанию)",
    "settings.retention.enable_checkbox": "Включить автоматическую очистку сессий",
    "settings.retention.enable_tooltip": (
        "По умолчанию выключено — история чатов хранится бессрочно, пока вы сами не включите."
    ),
    "settings.retention.days_label": "Хранить сессии:",
    "settings.retention.days_suffix": " дн.",
    "settings.retention.unlimited": "Без лимита",
    "settings.retention.max_sessions_label": "Макс. число сессий:",
    "settings.retention.sessions_suffix": " сессий",
    "settings.retention.archived_only": "Только архивные сессии",
    "settings.retention.archived_only_tooltip": (
        "Удалять только архивные сессии и никогда не удалять обычные чаты."
    ),
    "settings.retention.prune_now_btn": "Очистить сейчас...",
    "settings.retention.prune_now_tooltip": (
        "Предпросмотр и удаление старых сессий по указанным выше правилам"
    ),
    "settings.retention.confirm_title": "Очистка старых сессий",
    "settings.retention.confirm_body": (
        "Будет безвозвратно удалено сессий: {count} (освободится {bytes} байт). Продолжить?"
    ),
    "settings.retention.result_summary": "Удалено сессий: {count} (освобождено {bytes} байт).",
    "settings.retention.result_dry_run": (
        "Предпросмотр: будет удалено сессий: {count} ({bytes} байт)."
    ),
    "settings.retention.result_none": "Нет сессий, подходящих под текущие условия очистки.",
    "settings.skills.list_header": "Скиллы (отметьте для включения)",
    "settings.skills.new_btn": "+ Новый скилл",
    "settings.skills.name_label": "Имя скилла:",
    "settings.skills.name_placeholder": "напр. my-deploy-skill (строчными через дефис)",
    "settings.skills.source_label": "Источник:",
    "settings.skills.description_label": "Описание:",
    "settings.skills.description_placeholder": "Краткое описание, видимое агенту в списке скиллов",
    "settings.skills.always_apply": (
        "Всегда активен при включении (подключать автоматически без /skill)"
    ),
    "settings.skills.body_label": "Инструкции (текст SKILL.md):",
    "settings.skills.body_placeholder": (
        "Markdown-инструкции, которые агент выполняет при активации скилла."
    ),
    "settings.skills.save_btn": "Сохранить скилл",
    "settings.skills.customize_btn": "Настроить как пользовательский",
    "settings.skills.copy_to_user_btn": "Скопировать в пользовательские",
    "settings.skills.create_btn": "Создать скилл",
    "settings.skills.reset_builtin_btn": "Сбросить к встроенному",
    "settings.skills.scope.user_override": "польз. переопр.",
    "settings.skills.scope.builtin": "Встроенный (в поставке codex-py)",
    "settings.skills.scope.user": "Пользовательский ({path})",
    "settings.skills.scope.other": "{scope} ({path})",
    "settings.skills.scope.new_user": (
        "Новый пользовательский скилл (~/.codex-py/skills/<name>/SKILL.md)"
    ),
    "settings.skills.read_error": "(не удалось прочитать скилл: {error})",
    "settings.skills.create_hint": (
        "Заполните имя, описание и инструкции, затем нажмите «Создать скилл»."
    ),
    "settings.skills.saved_status": "Сохранено: {path}",
    "settings.skills.reset_status": "Скилл «{name}» сброшен к встроенной версии.",
    "settings.skills.deleted_status": "Скилл «{name}» удалён.",
    "settings.workflow.defaults_group": "Параметры долгих задач по умолчанию",
    "settings.workflow.context_strategy_label": "Стратегия контекста:",
    "settings.workflow.fix_policy_label": "Политика исправлений супервайзера:",
    "settings.workflow.require_approval": (
        "Требовать утверждение плана и спецификации до написания кода"
    ),
    "settings.workflow.use_worktree": "Запускать workflow в изолированном Git worktree",
    "settings.workflow.parallel_worktrees": "Изолировать Ralph-воркеры в отдельных worktree",
    "settings.workflow.auto_checkpoint": (
        "Автоматическая контрольная точка перед каждой итерацией (откат Best-of-N)"
    ),
    "settings.workflow.visual_qa": "Включить визуальные / E2E QA-проверки",
    "settings.workflow.max_iterations_label": "Макс. итераций:",
    "settings.workflow.max_retries_label": "Макс. повторов воркера на этап:",
    "settings.workflow.stall_limit_label": "Лимит застоя (остановка без прогресса):",
    "settings.workflow.verify_commands_label": (
        "Команды проверки по умолчанию (по одной на строку):"
    ),
    "settings.workflow.verify_commands_placeholder": "По одной команде на строку (напр. pytest -q)",
    "settings.workflow.queues_group": (
        "Приоритетные очереди Failover (защита от лимитов и квот)"
    ),
    "settings.workflow.queues_hint": (
        "Модели пробуются в порядке приоритета (сначала #1). При исчерпании квоты или "
        "лимита запросов цель уходит на паузу и автоматически срабатывает переключение "
        "на следующую активную цель."
    ),
    "settings.workflow.queue_tab.general": "Общий Failover",
    "settings.workflow.queue_tab.lead": "Lead / Strong (Планировщик и Супервайзер)",
    "settings.workflow.queue_tab.worker": "Воркер (Ralph)",
    "settings.workflow.queue_tab.evaluator": "Оценщик (QA)",
    "settings.queue.up_btn": "▲ Вверх",
    "settings.queue.down_btn": "▼ Вниз",
    "settings.queue.toggle_btn": "Вкл / Выкл",
    "settings.queue.remove_btn": "Удалить",
    "settings.queue.add_btn": "+ Добавить",
    "settings.queue.model_picker_placeholder": "Выберите сохранённую модель...",
    "settings.queue.effort_tooltip": "Необязательный уровень рассуждений для этой цели",
    "settings.queue.cooldown_tooltip": (
        "Пауза в секундах после превышения лимита / квоты перед повторной попыткой"
    ),
    "settings.queue.status_on": "ВКЛ",
    "settings.queue.status_off": "ВЫКЛ",
    "settings.queue.effort_default": "по умолч.",
    "settings.queue.entry_format": (
        "[{status}] #{num} {provider} / {model} [{effort}] (пауза {cooldown} сек)"
    ),
}

TRANSLATIONS: dict[Language, dict[str, str]] = {
    "en": _EN,
    "ru": _RU,
}

__all__ = [
    "SUPPORTED_LANGUAGES",
    "TRANSLATIONS",
    "Language",
    "get_language",
    "normalize_language",
    "set_language",
    "tr",
]
